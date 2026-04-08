# Research Corpus

**Back to [[Home]]**

---

## Overview

`research/` is now the lightweight source zone that informs AEGIS.

It is not the product itself.

Think of it as:
- saved security source material in `research/raw-security/`
- a minimal external source list in `research/SOURCE_URLS.txt`
- a place to keep only the material that is worth carrying inside the main workspace

The compiled understanding should live in `wiki/`, not stay trapped in raw repos.

---

## Top-Level Sources

| Source | Access | What it contributes |
|---|---|---|
| Apex | external, URL kept in `research/SOURCE_URLS.txt` | agentic pentest CLI, swarm orchestration, findings registry ideas |
| PentAGI | external, URL kept in `research/SOURCE_URLS.txt` | automated security testing platform patterns and tool orchestration |
| Claude Bug Bounty | external, URL kept in `research/SOURCE_URLS.txt` | bug bounty workflow, commands, validation and chain ideas |
| Shannon | external, URL kept in `research/SOURCE_URLS.txt` | autonomous pentest framing, reporting, white-box comparison point |
| BugTraceAI-CLI | external, URL kept in `research/SOURCE_URLS.txt` | phase-oriented architecture and offensive workflow framing |
| Hermes Agent | external, URL kept in `research/SOURCE_URLS.txt` | memory, skills, learning-loop, tooling and agent-platform ideas |
| LuaN1aoAgent | external, URL kept in `research/SOURCE_URLS.txt` | planner-executor-reflector, causal reasoning, knowledge-service ideas |
| Raw Security Corpus | `research/raw-security` | saved reports, articles, advisories, papers, payload notes, and images |

---

## How To Read This Corpus

Use the research zone for:
- raw saved security material that will be distilled into the KB
- a lightweight registry of outside repos we may want to re-clone later
- architecture comparison without carrying full third-party repos in the workspace

Do not treat it as one source of truth.

AEGIS is compiling the best ideas into its own architecture rather than copying one repo wholesale.

---

## Current High-Value Themes

### Agent Orchestration

Most visible in:
- Apex
- PentAGI
- Hermes Agent
- LuaN1aoAgent

### Memory And Learning

Most visible in:
- Hermes Agent
- Claude Bug Bounty
- LuaN1aoAgent

### Security Methodology

Most visible in:
- Claude Bug Bounty
- Shannon
- BugTraceAI-CLI
- Apex

### Validation And Reporting

Most visible in:
- Shannon
- Claude Bug Bounty
- PentAGI

---

## Suggested Compile Pattern

The vault structure that fits this repo best is:

```
research/   -> source URLs + raw security material
research/raw-security/ -> saved security articles, reports, payload notes
wiki/KB/    -> curated security knowledge base
wiki/       -> compiled notes and cross-links
wiki/generated/ -> machine-generated file manifests
aegis/      -> runtime implementation
tests/      -> proof that the implementation matches the notes
```

That keeps source material, understanding, code, and verification cleanly separated.

---

## Related

- [[Home]]
- [[Architecture]]
- [[Design Decisions]]
- [[Security Knowledge Base]]
- [[Research Ingest Workflow]]
- [[Security Research Source Map]]
- [[Research Files]]
- [[File Index]]
