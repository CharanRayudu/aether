# Memory System

**Back to [[Home]]** | See also: [[Reasoning Layer]], [[Validation Layer]]

---

## Overview

AEGIS has three distinct layers of memory because one store cannot serve every kind of learning.

| Layer | Stores | Answers |
|---|---|---|
| **Episodic** | EpisodicMemory | What happened on this scan? |
| **Genealogical** | TechniqueGenealogy | Which payload families work in which contexts? |
| **Taxonomic** | FailureTaxonomy | Why did things fail, and how to avoid repeating it? |
| **Structural** | KnowledgeGraph | What entities exist and how are they related? |
| **Operational** | FindingsDB, HuntJournal | What findings are confirmed? What did we do? |
| **Retrieval** | VectorStore, SkillStore | Semantic search over past knowledge |

---

## EpisodicMemory

**File:** `aegis/memory/episodic_memory.py`

Stores the full causal trace of each hypothesis test — not just "XSS found" but the complete reasoning chain from observation to outcome.

**Episode lifecycle:**

```python
ep = mem.start_episode(title="...", target="app.test", vuln_type="xss",
                       endpoint="/search", parameter="q", hypothesis_id="h-1")
ep.add_step(ActionType.TEST, "Sent payload", data={...})
ep.close(OutcomeType.CONFIRMED, severity="high", insights=["reflected in <script>"])
mem.save_episode(ep)
```

**Key methods:**

| Method | Returns |
|---|---|
| `get_successful_episodes(vuln_type, target, tech)` | Confirmed episodes matching filters |
| `get_successful_patterns(limit=20)` | Generalized patterns for ReconRanker — endpoint `/api/users/42` → `/api/users/{id}` |
| `get_winning_strategies(vuln_type, tech, waf)` | Step sequences that led to confirmed findings |
| `get_waf_bypass_insights(waf)` | Evasion knowledge from past blocked episodes |
| `to_llm_context(limit=10)` | Formatted for direct LLM injection |

**OutcomeType:** `CONFIRMED`, `REFUTED`, `BLOCKED`, `TIMEOUT`, `ERROR`, `PARTIAL`

Persistence: JSONL at `{data_dir}/episodic_memory.jsonl`

---

## TechniqueGenealogy

**File:** `aegis/memory/technique_genealogy.py`

Maps the family tree of attack techniques. 35+ seed techniques pre-loaded. New techniques recorded at runtime when validation succeeds.

**Seed families:**
- **XSS**: basic → img → svg (WAF bypass) → details, template, attr, js-break, math/mtext
- **SQLi**: base → union → blind-bool → blind-time → error-based → comment-space → double-encode
- **SSRF**: base → aws-metadata → ipv6-bypass → decimal-IP → DNS rebinding
- **SSTI**: base → jinja → twig
- **Command injection**: base → pipe → subshell → backtick → newline encoding bypass

**Key methods:**

| Method | What it does |
|---|---|
| `record_use(technique_id, success, context, blocked)` | Update usage stats |
| `suggest_alternatives(failed_id, waf, tech_stack)` | Siblings + WAF-bypass variants (scored by success_rate + context match) |
| `suggest_escalation(successful_id)` | Children + escalation tags after a success |
| `to_llm_context(category, top_n=10)` | Top performers formatted for LLM |

`Technique.success_rate` = `times_succeeded / times_used`

Persistence: JSON (only techniques with `times_used > 0`)

---

## KnowledgeGraph

**File:** `aegis/memory/knowledge_graph.py`

NetworkX `DiGraph` tracking all target entities and their relationships.

**Node types:** `DOMAIN`, `HOST`, `ENDPOINT`, `PARAMETER`, `TECHNOLOGY`, `VULNERABILITY`, `TECHNIQUE`

**VulnState progression:** `HYPOTHESIS` → `TESTING` → `CONFIRMED` → `REPORTED` (or `FALSE_POSITIVE`)

**Key methods:**

| Method | What it does |
|---|---|
| `add_endpoint(endpoint, host, method)` | Endpoint node + edge to host |
| `add_vulnerability(vuln_id, endpoint_id, vuln_type, severity, state)` | Vuln node + edge to endpoint |
| `update_vuln_state(vuln_id, state)` | Progress a vuln through its state machine |
| `get_untested_endpoints()` | Endpoints with no vulnerability node yet |
| `get_confirmed_vulns()` | Filter to CONFIRMED state |
| `save()` / `_load()` | JSON persistence via `nx.node_link_graph()` |

Node ID format: `{host}:{method}:{endpoint}` for endpoints, `{endpoint_id}:{param}` for parameters.

---

## FailureTaxonomy

**File:** `aegis/memory/failure_taxonomy.py`

Classifies why a hypothesis failed using L0-L5 failure levels. Feeds prevention rules back into future ranking.

---

## FindingsDB

**File:** `aegis/memory/findings_db.py`

SQLite with FTS5 full-text search. Canonical store for confirmed findings with state tracking and deduplication.

---

## HuntJournal + PatternDB

**File:** `aegis/memory/hunt_journal.py`

JSONL append-only action log. `PatternDB` sub-component stores reusable success patterns extracted across runs.

---

## SkillStore + VectorStore

**Files:** `aegis/memory/skill_store.py`, `aegis/memory/vector_store.py`

TF-IDF semantic search over past knowledge. `SkillStore` stores reusable skill documents (Hermes-style). `VectorStore` retrieves similar past cases by embedding similarity.

---

## Closed Learning Loop

```
observe → hypothesize → validate
  → EpisodicMemory (what happened)
  → TechniqueGenealogy (what worked)
  → FailureTaxonomy (what failed and why)
  → bias the next scan's HypothesisRanker
```

Memory is not archival. It actively feeds the next scan's ranking and payload selection.

---

## Related

- [[Core Engine]]
- [[Reasoning Layer]]
- [[Validation Layer]]
- [[Tests]]
