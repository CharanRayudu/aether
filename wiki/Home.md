# AEGIS — Knowledge Base

> Autonomous Black-Box Bug Bounty System  
> Mental model: **observe → model → hypothesize → validate → learn**

---

## 🗺️ Navigation

| Area | What's there |
|---|---|
| [[Architecture]] | System overview, data flow, 7-phase pipeline |
| [[Pipeline Phases]] | All 7 phases in detail |
| [[Core Engine]] | HTTPEngine, WorldModel, ValidationPipeline |
| [[Agents]] | Orchestrator, phase agents, specialists |
| [[Memory System]] | EpisodicMemory, KnowledgeGraph, all stores |
| [[Observation Layer]] | NativeCrawler, AuthMatrix, StateExplorer |
| [[Reasoning Layer]] | HypothesisGenerator, Ranker, VariantDiscovery |
| [[Validation Layer]] | DifferentialOracle, ReplayHarness, BlastRadius |
| [[Specialists]] | 14 specialist exploit agents |
| [[Design Decisions]] | Key architectural choices and why |
| [[Tests]] | Test structure and coverage |
| [[Research Corpus]] | Raw source repos and what AEGIS borrows from them |
| [[Security Knowledge Base]] | Curated security and agent-architecture knowledge layer |
| [[File Index]] | Exhaustive generated file manifests for the workspace |

---

## ⚡ Quick Facts

- **105 tests** passing
- **Native HTTP everywhere** — no curl fallbacks in core paths
- **14 specialists** — all use `_native_request()` via shared HTTPEngine
- **3 memory layers** — episodic (what happened), genealogy (what worked), taxonomy (what failed)
- **External tools** — sqlmap, dalfox, nuclei, subfinder are all optional adapters gated by `is_tool_available()`

---

## 📁 Project Structure

```
aegis/
├── agents/
│   ├── orchestrator.py          ← master coordinator
│   ├── phases/                  ← 7-phase pipeline agents
│   └── specialists/             ← 14 exploit specialists
├── core/
│   ├── http_engine.py           ← THE shared request path
│   ├── world_model/             ← structured target model
│   ├── validation/              ← canonical validation pipeline
│   └── reasoning/               ← hypothesis engine
├── observe/
│   ├── native_crawler.py        ← primary recon (feeds WorldModel)
│   ├── auth_matrix.py           ← permission boundary testing
│   └── state_explorer.py        ← workflow/state machine fuzzing
└── memory/
    ├── episodic_memory.py       ← scan history
    ├── knowledge_graph.py       ← entity relationships
    └── technique_genealogy.py   ← what worked where
```
