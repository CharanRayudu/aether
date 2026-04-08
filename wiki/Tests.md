# Tests

**Back to [[Home]]** | See also: [[Architecture]], [[Core Engine]]

---

## Overview

**105 tests passing.** Three test files, each proving a different architectural claim.

| File | Tests | What it proves |
|---|---|---|
| `tests/test_aegis.py` | ~86 | Core components, memory, graph, agents, observation layer |
| `tests/test_dehybridization.py` | 14 | No subprocess HTTP anywhere in core paths or specialists |
| `tests/test_e2e_native_path.py` | 5 | Native path works end-to-end from crawl to memory |

---

## test_aegis.py — Core Coverage

Test classes and what they cover:

| Class | Covers |
|---|---|
| `TestConfig` | Model defaults, env loading, target scope |
| `TestScopeEnforcer` | Domain validation, wildcard scoping, path exclusion, command validation |
| `TestToolRunner` | External tool gating, `is_tool_available()` |
| `TestFindingsDB` | SQLite persistence, FTS5 search, deduplication |
| `TestKnowledgeGraph` | Node/edge creation, state progression, untested endpoint query |
| `TestHuntJournal` | Append-only log, pattern extraction |
| `TestVectorStore` | TF-IDF indexing and retrieval |
| `TestEpisodicMemory` | Episode lifecycle, `get_successful_patterns()` |
| `TestTechniqueGenealogy` | Seed techniques, `suggest_alternatives()`, success tracking |
| `TestHypothesisGenerator` | Rule-based generation from data flows, auth boundaries, tech stack |
| `TestHypothesisRanker` | 8-signal scoring, expected value ordering |
| `TestNativeCrawler` | Link extraction, form discovery, WorldModel feeding |
| `TestAuthMatrixBuilder` | Role probing, IDOR detection, violation classification |
| `TestStateExplorer` | Workflow pattern matching, fuzz strategy generation |

---

## test_dehybridization.py — Architecture Proof

14 tests proving the de-hybridization claim is real, not aspirational.

**TestNativeReconNoSubprocess** (2 tests)
- Spy on `subprocess.run` and `subprocess.Popen`
- Run NativeCrawler and AuthMatrixBuilder
- Assert: 0 subprocess calls during native recon

**TestSpecialistsUseNativeRequest** (6 tests)
- Inject a mock HTTPEngine into each specialist
- Run `test_lfi`, `test_csrf`, `test_redirect`, `test_xxe`
- Assert: specialist's `_native_request` was called; response parsed from mock

**TestExternalToolAdaptersOptional** (5 tests)
- Set `is_tool_available()` to return `False`
- Call `run_sqlmap`, `run_dalfox`, `run_commix`, `validate_template`, `sweep_scope`
- Assert: returns `{"skipped": True}` without raising

**TestValidatePipelinePath** (1 test)
- Mock `ValidationPipeline.validate`
- Run ValidateAgent
- Assert: `pipeline.validate` was called; LLM not called for validation logic

---

## test_e2e_native_path.py — End-to-End Native Chain

5 tests proving the full `observe → model → hypothesize → validate → learn` chain.

| Test | What it proves |
|---|---|
| `test_crawl_feeds_world_model` | NativeCrawler calls `observe_exchange()` for each crawled URL |
| `test_auth_matrix_violations_produce_hypothesis_inputs` | Permission violations output typed `hypothesis_inputs` |
| `test_validation_pipeline_confirmed_verdict_produces_finding` | Pipeline returns `CONFIRMED` and populates evidence + blast_radius |
| `test_episodic_memory_get_successful_patterns` | Confirmed episode → `get_successful_patterns()` returns generalized pattern dict |
| `test_full_native_chain_no_subprocess` | Full crawl → hypothesis → validate chain with subprocess spy = 0 calls |

---

## What the Tests Validate

The test suite is validating a design claim, not just behavior:

```
observe → model → hypothesize → validate → learn
```

If the tests pass:
- WorldModel is fed by every request ✓
- Hypotheses come from structured observations ✓
- Validation uses one canonical pipeline ✓
- Outcomes are persisted to episodic memory ✓
- No subprocess HTTP anywhere in the chain ✓

If a test in `test_dehybridization.py` starts failing, something re-introduced a curl fallback.

---

## Related

- [[Architecture]]
- [[Core Engine]]
- [[Observation Layer]]
- [[Validation Layer]]
