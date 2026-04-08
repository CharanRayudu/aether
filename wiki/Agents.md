# Agents

**Back to [[Home]]** | See also: [[Pipeline Phases]], [[Specialists]]

---

## Orchestrator

**File:** `aegis/agents/orchestrator.py`

Master coordinator driving the full 7-phase pipeline. Architecture: **P-E-R** (Planner → Executor → Reflector).

**Subsystems wired at init:**

| Attribute | What it is |
|---|---|
| `http_engine` | The one shared HTTPEngine |
| `world_model` | WorldModel auto-fed by every request |
| `validation_pipeline` | Canonical ValidationPipeline injected into exploit + validate |
| `hypothesis_generator` | Rule-based HypothesisGenerator |
| `hypothesis_ranker` | 8-signal HypothesisRanker |
| `variant_engine` | VariantDiscoveryEngine |
| `episodic_memory` | Causal episode traces |
| `technique_genealogy` | Attack technique family trees |
| `failure_taxonomy` | L0-L5 failure classification |
| `knowledge_graph` | NetworkX entity graph |
| `findings_db` | SQLite findings persistence |
| `hunt_journal` | Append-only action log |
| `blast_mapper` | BlastRadiusMapper |
| `oast_manager` | Out-of-band callback confirmation (non-blocking) |
| `causal_graph` | CausalGraphReasoner — enforces Evidence → Hypothesis → Vuln → Exploit chain |
| `context_compressor` | Compresses long sessions automatically |

**Key methods:**
- `run_full_scan(target, notify)` — executes all 7 phases sequentially
- `_create_phase_agent(phase_name)` — factory: returns the right agent for each phase
- `_build_phase_context(phase_name, state)` — assembles the context dict each agent receives
- `_populate_graph_from_recon(recon_data)` — ingests crawl results into KnowledgeGraph
- `_check_operator_bump()` — reads a file mid-run for operator guidance injection

**PipelineState** dataclass fields: `target`, `scan_id`, `current_phase`, `scope_data`, `recon_data`, `analysis_candidates`, `confirmed_vulns`, `validated_findings`, `tech_stack`, `start_time`, `completed`, `error`.

---

## BaseAgent

**File:** `aegis/agents/__init__.py`

Abstract base all agents inherit. Implements the **ReACT loop** (Reason → Act → Observe → Repeat).

```python
# The only HTTP call pattern:
r = await self._native_request(url, method="POST", headers={...}, body="{...}")
# status = r["status_code"], body = r["body"]

# As a specific auth role:
r = await self._native_request_as("admin", url)
```

**Key methods:**

| Method | What it does |
|---|---|
| `_native_request(url, ...)` | HTTPEngine call; returns `{"error": "no_http_engine"}` if unavailable — no curl fallback |
| `_native_request_as(role, url, ...)` | Same but injects role session tokens; auto-populates AuthBoundaryGraph |
| `run(context)` | Drives the ReACT loop — LLM + tool execution |
| `scope` (property) | Lazy-init ScopeEnforcer from config domains |

**Abstract interface** every subclass must implement:
- `name` — string identifier
- `system_prompt` — agent instructions
- `get_tools()` — OpenAI function-calling tool definitions
- `execute_tool(tool_name, arguments)` — tool dispatch

**Loop safety:**
- `LoopDetector` tracks last 6 actions; vetoes if same action repeats 3+ times in that window
- Context auto-compressed when message history grows large
- Tool output truncated to 10,000 chars to prevent context explosion

**AgentResult** fields: `agent_name`, `success`, `findings`, `data`, `iterations`, `duration`, `error`.

---

## Injection Model

When the orchestrator creates a phase agent it injects:
- `http_engine` → shared across every phase and specialist
- `world_model` → same instance fed by every request
- `context_compressor` → shared compression

Extra injection for validation-heavy phases:
- `exploit` and `validate` both get `validation_pipeline`

The same core objects are reused — not rebuilt — across every phase of a scan.

---

## Phase Agents

| Phase | File | Primary mechanism |
|---|---|---|
| Scope | `aegis/agents/phases/scope_agent.py` | config + native HTTP probe |
| Recon | `aegis/agents/phases/recon_agent.py` | NativeCrawler + AuthMatrix + StateExplorer |
| Analysis | `aegis/agents/phases/analysis_agent.py` | HypothesisGenerator (rule-based) + LLM gap fill |
| Exploit | `aegis/agents/phases/exploit_agent.py` | ValidationPipeline × each hypothesis |
| Validate | `aegis/agents/phases/validate_agent.py` | ValidationPipeline + 7Q Gate |
| Report | `aegis/agents/phases/report_agent.py` | structured findings → platform submission |
| Learn | `aegis/agents/phases/learn_agent.py` | EpisodicMemory + TechniqueGenealogy update |

See [[Pipeline Phases]] for per-phase detail.

---

## Specialists

**Factory:** `aegis/agents/specialists/__init__.py` — 14 agents, one per vuln class.

All use `_native_request()` via the shared HTTPEngine. Optional tool adapters (`sqlmap`, `dalfox`, `commix`) are gated with `is_tool_available()` and return `{"skipped": True}` when absent.

See [[Specialists]] for the full table.

---

## Personas

**File:** `aegis/agents/personas/__init__.py`

Multiple reasoning lenses: bug hunter, code auditor, red team operator, skeptical reviewer. Used for consensus and final scrutiny — not the primary execution path.

---

## Related

- [[Architecture]]
- [[Pipeline Phases]]
- [[Core Engine]]
- [[Specialists]]
