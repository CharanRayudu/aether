# AEGIS Hunter — Autonomous Black-Box Bug Bounty System

AEGIS is a fully autonomous AI bug bounty agent built on a **hypothesis-driven, native-first** architecture. It runs a **7-phase pipeline** powered by a **structured world model**, **semantic reasoning engine**, **differential validation**, and a **multi-layer memory system** that learns across scans.

Canonical architecture loop:

`observe -> model -> hypothesize -> validate -> learn`

```
    ___   _____ ______________
   /   | / ____/ ____/  _/ ___/
  / /| |/ __/ / / __ / / \__ \
 / ___ / /___/ /_/ // / ___/ /
/_/  |_\____/\____/___//____/
  Autonomous Bug Bounty Hunter
```

## Repository Zones

AEGIS is organized into six explicit repo zones:

| Zone | Purpose |
|---|---|
| `aegis/` | Product runtime package: foundation, engine, shell, adapters, plus compatibility facades |
| `tests/` | Product-level verification and compatibility tests |
| `docs/` | Human-facing architecture and user documentation |
| `wiki/` | Curated Obsidian knowledge base and generated indexes |
| `research/` | Raw external corpus and reference material, not part of the runtime surface |
| `scripts/` | Repo maintenance helpers and index generation |

Runtime artifacts such as `logs/`, `.tmp_test_runs/`, and `pytest-cache-files-*` are intentionally treated as operational byproducts rather than navigational content.

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                     OUTER RING (I/O)                         │
│  CLI ──► Orchestrator ──► Notifications (Discord/TG/Slack)   │
└────────────────────┬─────────────────────────────────────────┘
                     │
┌────────────────────▼─────────────────────────────────────────┐
│                 MIDDLE RING (Decisions)                       │
│                                                              │
│  Phase 1: SCOPE     ──► ScopeEnforcer + TargetScope          │
│  Phase 2: RECON     ──► NativeCrawler + SourceInferrer       │
│                         + BackendModelInferrer                │
│  Phase 3: ANALYSIS  ──► WorldModel + HypothesisGenerator     │
│                         + HypothesisRanker                   │
│  Phase 4: EXPLOIT   ──► ValidationPipeline + ChainPlanner    │
│                         + 14 Specialist Subagents             │
│  Phase 5: VALIDATE  ──► DifferentialOracle + Replay + 7Q Gate│
│  Phase 6: REPORT    ──► HackerOne / Bugcrowd / Intigriti    │
│  Phase 7: LEARN     ──► SemanticLearner + SkillStore + KG    │
│                                                              │
└────────────────────┬─────────────────────────────────────────┘
                     │
┌────────────────────▼─────────────────────────────────────────┐
│                  CORE RING (Primitives)                       │
│  HTTPEngine · ScopeEnforcer · SessionManager · WAFEvasion    │
│                                                              │
│  Memory: FindingsDB · KnowledgeGraph · EpisodicMemory        │
│          HuntJournal · PatternDB · VectorStore · SkillStore   │
└──────────────────────────────────────────────────────────────┘
```

### Active Runtime Path

The primary execution path is **native-first and hypothesis-driven** — LLM agents serve as fallbacks for what the structured pipeline cannot cover:

```
NativeCrawler → WorldModel → SourceInferrer → BackendModelInferrer
    │
    ▼
HypothesisGenerator (rule-based, multi-source) → HypothesisRanker
    │
    ▼
ValidationPipeline (differential oracle → replay → blast radius)
    │
    ├── PartialSignalTracker (inconclusive → angle retries)
    ├── ExploitChainPlanner (multi-hop from BackendModel)
    └── Same-scan variant requeue
    │
    ▼
7Q Gate → promote / review / discard
    │
    ▼
SemanticLearner (episodes → attack rules for next scan)
```

## Key Features

| Feature | Details |
|---------|---------|
| **7-Phase Pipeline** | SCOPE → RECON → ANALYSIS → EXPLOIT → VALIDATE → REPORT → LEARN |
| **Native-First Recon** | `NativeCrawler` + `SourceInferrer` + `BackendModelInferrer` — no external tools required |
| **Hypothesis-Driven Analysis** | WorldModel → rule-based generation → multi-signal ranking (LLM only for novel gaps) |
| **Differential Validation** | `DifferentialOracle` + `ReplayHarness` + 7Q gate — not just confidence scoring |
| **14 Specialist Agents** | XSS, SQLi, SSRF, IDOR, RCE, LFI, XXE, Auth Bypass, CSRF, Open Redirect, JWT, Race Condition, Business Logic, API |
| **Semantic Learning** | `EpisodicMemory` → `SemanticLearner` → executable attack rules that improve across scans |
| **Multi-Hop Chains** | `ExploitChainPlanner` builds 4+ step attack chains from BackendModel entities/relationships |
| **Partial Signal Persistence** | Inconclusive results tracked and retried from multiple angles (method, encoding, role) |
| **WAF Evasion Engine** | 10 encoding types + Cloudflare/AWS WAF/Akamai vendor-specific bypasses + episodic bypass replay |
| **Same-Scan Variants** | Confirmed findings immediately re-queue variants within the current scan |
| **Full Persistence** | SQLite+FTS5, NetworkX graph, JSONL journal, TF-IDF vector store, episodic memory, skill docs |
| **Multi-Provider LLM** | OpenRouter, OpenAI, Codex CLI — per-agent model assignments |
| **Temporal Workflows** | ScanWorkflow, HuntWorkflow, DaemonWorkflow for durable execution |

## Quick Start

### What Is Actually Required?

AEGIS runs on a **native-first** path by default. That means:

- **Required to run AEGIS:** Python, the package install from `pyproject.toml`, your `.env`, and `config.yaml`
- **Optional for broader coverage:** external recon and specialist tools such as `subfinder`, `katana`, `sqlmap`, `dalfox`, `commix`, and `nuclei`
- **Optional for browser/screenshot validation:** Playwright browser binaries (`playwright install chromium`)

You do **not** need the external security tools to run a normal scan. If they are missing, the optional adapter paths are skipped gracefully and AEGIS stays on the native path.

```bash
# 1. Core install (required, Python >=3.12)
pip install -e .

# 2. Configure
cp .env.example .env
# Edit .env — add your OPENROUTER_API_KEY and targets to config.yaml

# 3. Check system status
aegis status

# 4. Run a scan (no Temporal needed)
aegis scan example.com

# 5. View results
aegis findings
aegis graph
```

## Commands

| Command | Description |
|---------|-------------|
| `aegis scan <target>` | Run full 7-phase pipeline |
| `aegis scan <target> --temporal` | Run via Temporal workflow |
| `aegis hunt <target>` | 24/7 autonomous hunting (continuous cycles) |
| `aegis daemon` | Cron-scheduled Temporal daemon |
| `aegis worker` | Start Temporal worker process |
| `aegis findings` | View findings (supports `--target`, `--severity`, `--search`) |
| `aegis graph` | Knowledge graph statistics |
| `aegis skills` | List accumulated attack skill documents |
| `aegis journal` | Hunt journal entries |
| `aegis status` | Configuration and health check |

## 7-Phase Pipeline

### Phase 1 — SCOPE

Ingests program scope from `config.yaml`: domains, wildcard scopes, excluded paths, platform. `ScopeEnforcer` validates all URLs/domains/commands for every subsequent phase.

### Phase 2 — RECON

**Native-first** attack surface discovery. External tools are optional adapters, not the primary path:

- **`NativeCrawler`** — in-scope HTTP crawl, endpoint/API discovery, feeds WorldModel on every exchange
- **`SourceInferrer`** — infers framework (Django, Rails, Express, Laravel, Spring), ORM, database, auth pattern from response headers, errors, and timing
- **`BackendModelInferrer`** — builds entity/relationship/missing-operation model from crawl data (e.g., "order has user_id FK → IDOR on creation")
- **`AuthMatrixBuilder`** — endpoint × role permission matrix for access control issues
- **`StateExplorer`** — workflow state machine inference + invalid transition fuzzing

Optional external tools (gracefully skipped if missing): subfinder, httpx, katana, ffuf, nmap, wafw00f, gau, gospider.

### Phase 3 — ANALYSIS

**World-model + rule-based hypothesis generation first.** LLM is used only for novel gaps (business logic, unknown protocols, attack chains).

The `HypothesisGenerator` produces hypotheses from multiple sources:
- **Data flows** — injection sinks, tainted parameters
- **Auth boundaries** — missing/broken access controls
- **State model** — workflow bypass opportunities
- **Trust boundaries** — parser mismatches, WAF bypass
- **Source inference** — ORM-specific SQLi payloads, framework path probes, JWT attacks
- **Backend model** — IDOR on creation, missing CRUD operations, unvalidated FK writes
- **Learned rules** — attack rules synthesized from past successful episodes
- **WAF bypass** — episodic bypass insights replayed as payload mutations

`HypothesisRanker` scores with: evidence strength, severity, historical success, target fit (source inference), novelty, chain potential, and failure-taxonomy skip rules.

> **Note:** A 6-persona consensus engine exists in `consensus.py` (Bug Hunter, Code Auditor, Pentester, Security Researcher, Red Team, Skeptic) but is not the primary analysis gate in the current native-first architecture.

### Phase 4 — EXPLOIT

**ValidationPipeline-first**, with specialist agents for tool-heavy classes:

1. **Ranked hypotheses** are validated through the `ValidationPipeline` (differential oracle → replay → blast radius)
2. **Same-scan variant requeue** — confirmed findings immediately re-queue variants via `deque`
3. **Partial signal retries** — inconclusive results are retried with mutated requests (different HTTP method, encoding, auth role)
4. **Multi-hop chain planning** — `ExploitChainPlanner` builds attack chains from BackendModel entities/relationships/missing operations
5. **14 specialist subagents** handle tool-heavy vulnerability classes:

```
XSS        — dalfox, payload reflection, browser verification
SQLi       — sqlmap, time-based blind, error-based extraction
SSRF       — ssrfmap, URL encoding, internal IP probing
IDOR       — object walking, privilege escalation testing
RCE        — commix, SSTI detection, command injection
LFI        — path traversal, PHP wrapper testing
XXE        — entity injection, DTD exfiltration
Auth Bypass — verb tampering, header injection
CSRF       — token absence/fixation, PoC HTML generation
Open Redirect — redirect parameter fuzzing
JWT/Session — alg:none, key confusion, jwt_tool
Race Condition — concurrent request timing
Business Logic — mass assignment, workflow abuse
API        — GraphQL introspection, batching, versioning
```

### Phase 5 — VALIDATE

**Pipeline-first validation**, not confidence-scoring-first:

1. `ValidationPipeline` runs: `DifferentialOracle` (benign vs exploit semantic diff) → `ReplayHarness` (clean-state reproduction) → blast radius mapping
2. **7Q gate** evaluates the pipeline result — pass/fail determines promotion
3. Promotion thresholds: confidence ≥0.8 → auto-promote, otherwise → human review
4. `PartialSignalTracker` records inconclusive results for angle-based retries

> **Note:** `ConfidenceScorer` exists and scores on 6 factors (PoC reproducibility, consensus agreement, evidence quality, impact severity, FP penalty, validation confirmation) but is used on the LLM/tooling fallback path, not as the primary validation driver.

### Phase 6 — REPORT

Generates platform-formatted reports for HackerOne, Bugcrowd, or Intigriti with:
- CVSS 3.1 score calculation
- CWE mapping (18 vulnerability types)
- Proof-of-concept with reproduction steps
- Impact analysis and remediation guidance
- Saved as Markdown + JSON in `data/reports/`

### Phase 7 — LEARN

- **`SemanticLearner`** synthesizes executable attack rules from successful episodic memory clusters
- Stores successful techniques as **SkillStore** documents
- Updates **KnowledgeGraph** with vulnerability nodes and relationships
- Logs to **HuntJournal** (append-only JSONL)
- Adds patterns to **PatternDB** for future scan prioritization
- **`FailureTaxonomy`** categorizes failures → skip rules for the ranker
- **`TechniqueGenealogy`** tracks attack technique lineage and variations

## Memory Systems

| System | Backend | Purpose |
|--------|---------|---------|
| `FindingsDB` | SQLite + FTS5 | Persistent findings with dedup + full-text search |
| `KnowledgeGraph` | NetworkX DiGraph | Hosts, endpoints, vulns, techniques, relationships |
| `EpisodicMemory` | JSONL | Full causal episodes (observe → hypothesize → test → adapt → outcome) |
| `HuntJournal` | JSONL | Append-only action log |
| `PatternDB` | JSON | Successful payload patterns per tech stack |
| `VectorStore` | TF-IDF + cosine | Semantic finding search |
| `SkillStore` | JSON | Reusable attack skill documents |
| `SemanticLearner` | JSONL | Synthesized attack rules from episode clusters |
| `FailureTaxonomy` | JSONL | Categorized failure patterns → ranker skip rules |
| `TechniqueGenealogy` | JSONL | Attack technique lineage and variations |

## LLM Configuration

Per-agent model assignment — swap any model without code changes:

```env
# Provider
AEGIS_LLM_PROVIDER=openrouter       # openrouter | openai | codex
OPENROUTER_API_KEY=sk-or-...

# Phase agents
AEGIS_MODEL_ORCHESTRATOR=anthropic/claude-opus-4
AEGIS_MODEL_SCOPE=google/gemini-2.5-flash
AEGIS_MODEL_RECON=google/gemini-2.5-flash
AEGIS_MODEL_ANALYSIS=anthropic/claude-sonnet-4-6
AEGIS_MODEL_EXPLOIT=anthropic/claude-sonnet-4-6
AEGIS_MODEL_VALIDATE=anthropic/claude-sonnet-4-6
AEGIS_MODEL_REPORT=deepseek/deepseek-r1
AEGIS_MODEL_LEARN=google/gemini-2.5-flash

# Personas (fallback consensus path)
AEGIS_MODEL_PERSONA_HUNTER=...
AEGIS_MODEL_PERSONA_AUDITOR=...
AEGIS_MODEL_PERSONA_PENTESTER=...
AEGIS_MODEL_PERSONA_RESEARCHER=...
AEGIS_MODEL_PERSONA_REDTEAM=...
AEGIS_MODEL_PERSONA_SKEPTIC=...

# Specialist default
AEGIS_MODEL_SPECIALIST_DEFAULT=...

# Thresholds
AEGIS_CONSENSUS_THRESHOLD=4         # out of 6 personas
AEGIS_CONFIDENCE_PROMOTION=80       # auto-promote gate
AEGIS_CONFIDENCE_REVIEW=50          # human review gate
```

## Security Tools

These are **optional coverage adapters**, not required dependencies.

- AEGIS runs without them on the native-first path
- Missing tools are skipped gracefully when their adapter paths are reached
- Install them only if you want extra recon enrichment, specialist automation, or browser-assisted validation

### Optional Recon / Coverage Tools

```bash
# Go tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/jaeles-project/gospider@latest
go install github.com/hahwul/dalfox/v2@latest

# Python tools
pip install wafw00f sqlmap commix
```

### Optional Browser Extras

The Python `playwright` package is already part of the AEGIS install. The extra step below is only needed if you want screenshot capture or browser-backed validation helpers.

```bash
pip install playwright && playwright install chromium
```

### Optional Specialist Utility

```bash
pip install jwt_tool
```

## Configuration

**`config.yaml`** — target scope:
```yaml
targets:
  - program_handle: "example-program"
    domains:
      - "example.com"
      - "api.example.com"
    wildcard_scopes:
      - "*.example.com"
    excluded_paths:
      - "/logout"
      - "/admin"
    excluded_vuln_types:
      - "self_xss"
    platform: "hackerone"
    max_rps: 10
```

**`.env`** — credentials and tuning (see `.env.example` for all options).

## 24/7 Autonomous Hunt Mode

```bash
# Start Temporal (durable workflow engine)
docker-compose up -d

# Start AEGIS worker
aegis worker &

# Run continuous hunt (25 cycles across all config targets)
aegis hunt example.com --cycles 25

# Or start the cron daemon (via Temporal)
aegis daemon

# Monitor Temporal UI at http://localhost:8233
```

## Project Structure

```
aegis/                              # ~95 Python modules
  __init__.py
  cli.py                            # 9 CLI commands (scan, hunt, daemon, worker, ...)
  core/
    __init__.py                     # AegisConfig, ModelConfig, TargetScope
    http_engine.py                  # Native HTTP with rate limiting + scope checks
    scope.py                        # ScopeEnforcer (all-phase safety gate)
    session_manager.py              # Multi-role cookie/header/token sessions
    tool_runner.py                  # CircuitBreaker + RateLimiter + audit log
    llm_router.py                   # Multi-provider per-agent LLM routing
    waf_evasion.py                  # WAFEvasionEngine (10 encodings + vendor bypasses)
    consensus.py                    # 6-persona consensus engine (fallback path)
    confidence.py                   # ConfidenceScorer (fallback scoring path)
    causal_graph.py                 # Evidence → Hypothesis → Vulnerability DAG
    bulletin_board.py               # Async-safe shared board for specialists
    oast_manager.py                 # Out-of-band callback URLs (blind SSRF/XSS/RCE)
    planner_reflector.py            # Hypothesis DAG planning + audit/veto
    blast_radius.py                 # Post-confirmation impact mapping
    intel_engine.py                 # CVE prioritization + cross-target patterns
    recon_ranker.py                 # 8-signal endpoint scoring → P1–P4 priority
    partial_signal_tracker.py       # Inconclusive result persistence + angle retries
    exploit_chain_planner.py        # Multi-hop attack chains from BackendModel
    response_analyzer.py            # Error fingerprints, reflection, headers
    differ.py                       # DifferentialAnalyzer for anomaly scoring
    nuclei_template_gen.py          # LLM-generated Nuclei YAML from confirmed vulns
    sploitus_client.py              # CVE/exploit intel search + caching
    context_compressor.py           # Long-run context compression
    reasoning/
      hypothesis_generator.py       # Rule-based multi-source hypothesis generation
      hypothesis_ranker.py          # Multi-signal ranking with skip rules
      hypothesis_executor.py        # Drives hypotheses through experiments
      variant_discovery.py          # Systematic variant discovery after confirmation
      semantic_differ.py            # Semantic HTTP response comparison
    validation/
      pipeline.py                   # Canonical: oracle → replay → blast → variants
      differential_oracle.py        # Baseline vs exploit attribution
      replay_harness.py             # Clean-state deterministic replay
      experiment_runner.py          # A/B experiment wrapper
    world_model/
      __init__.py                   # Facade: structured target understanding
      protocol_analyzer.py          # HTTP protocol analysis
      trust_boundary_mapper.py      # Trust boundary detection
      data_flow_tracker.py          # Tainted data flow tracking
      auth_boundary_graph.py        # Auth boundary graph
      app_state_model.py            # Application state model
    providers/                      # OpenRouter, OpenAI, Codex CLI
    primitives/                     # AuditLog, GateController, MessageBus
  agents/
    __init__.py                     # BaseAgent (ReACT), LoopDetector
    orchestrator.py                 # 7-phase pipeline driver + component wiring
    phases/
      scope_agent.py                # Phase 1: scope ingestion + domain probing
      recon_agent.py                # Phase 2: native crawl + source/backend inference
      analysis_agent.py             # Phase 3: world-model hypotheses + LLM novel pass
      exploit_agent.py              # Phase 4: pipeline validation + chains + variants
      validate_agent.py             # Phase 5: pipeline → 7Q gate → promote/discard
      report_agent.py               # Phase 6: platform-formatted reports
      learn_agent.py                # Phase 7: semantic learning + skill storage
    specialists/                    # 14 exploit subagents (xss, sqli, ssrf, ...)
    personas/                       # 6 persona definitions
  observe/
    native_crawler.py               # In-scope HTTP crawl + endpoint discovery
    auth_matrix.py                  # Endpoint × role permission matrix
    state_explorer.py               # Workflow state machine + transition fuzzing
    source_inferrer.py              # Framework/ORM/DB/auth inference from responses
    backend_model_inferrer.py       # Entity/relationship/missing-op model
  memory/
    findings_db.py                  # SQLite + FTS5 findings store
    knowledge_graph.py              # NetworkX DiGraph
    episodic_memory.py              # Full causal episodes (JSONL)
    hunt_journal.py                 # JSONL journal + PatternDB
    vector_store.py                 # TF-IDF semantic search
    skill_store.py                  # Reusable attack skill documents
    semantic_learner.py             # Episode → attack rule synthesis
    failure_taxonomy.py             # Categorized failure patterns
    technique_genealogy.py          # Attack technique lineage
  notifications/
    notifier.py                     # Discord, Telegram, Slack webhooks
  workflows/
    __init__.py                     # Temporal workflows + activities
    worker.py                       # Temporal worker registration
tests/                              # Product test suite
  test_aegis.py                     # Core unit tests (config, scope, tools, WAF, DB, ...)
  test_dehybridization.py           # Native recon path + specialist native requests
  test_e2e_native_path.py           # End-to-end native path
  test_source_inferrer.py           # Framework detection + ORM hypothesis generation
  test_backend_model_inferrer.py    # Entity extraction, relationships, missing ops
  test_partial_signal_tracker.py    # Inconclusive signals + angle mutations
  test_exploit_chain_planner.py     # Model-driven chain planning
  test_semantic_learner.py          # Rule synthesis from episodes
  test_within_scan_variants.py      # Same-scan variant requeue
  test_waf_bypass_generation.py     # WAF bypass → hypothesis pipeline
docker-compose.yaml                 # Temporal + PostgreSQL
config.yaml                         # Target scope definition
.env.example                        # All environment variables
pyproject.toml                      # aegis-hunter package (Python >=3.12)
```

## License

MIT
