# Security Knowledge Base

**Back to [[Home]]**

---

## Purpose

This is the curated, concept-centric layer of the vault.

It follows the workflow:

```
raw corpus -> compiled knowledge -> runtime system -> learned outputs -> back into knowledge
```

For this repo, that means:
- `research/` is the raw corpus
- `wiki/KB/` is the curated knowledge base
- `wiki/generated/` is the machine-generated file manifest layer
- `aegis/` is the runtime implementation
- `aegis/memory/` stores execution-time learning

This keeps the vault in a Karpathy-style shape while staying focused on security and agent architecture.

---

## What Belongs Here

Keep material that directly improves:
- black-box pentesting methodology
- bug bounty hunting workflow
- vulnerability reasoning
- validation and triage
- reporting and evidence standards
- agent architecture for security systems
- memory and learning loops for security agents

Do not optimize this layer for generic AI tooling or unrelated productivity notes.

---

## Main Hubs

| Hub | What it organizes |
|---|---|
| [[Bug Bounty Methodology]] | recon, prioritization, hunt loops, reporting flow |
| [[Web Vulnerability Classes]] | core web bug classes and what AEGIS should understand |
| [[Validation and Triage]] | proof standards, false-positive control, reproducibility |
| [[Security Agent Architecture]] | orchestration, world models, hypothesis systems, experiments |
| [[Security Memory and Learning]] | episodic memory, failures, techniques, reusable patterns |
| [[Security Research Notes]] | distilled articles, advisories, papers, and reports |
| [[Vulnerability Case Studies]] | concrete reports, exploit chains, and high-signal lessons |
| [[Payload Pattern Library]] | payload families, evidence signals, and failure modes |
| [[Framework Security Notes]] | framework quirks, dangerous defaults, and bug priors |
| [[Security Research Source Map]] | curated source repos and what they are good for |
| [[Research Ingest Workflow]] | how raw saved material becomes linked knowledge |

---

## How To Use It

1. Read raw material in `research/`
2. Save high-value reports, articles, advisories, papers, or payload research in `research/raw-security/`
3. Distill the idea into a concept note in `wiki/KB/`
4. Link the concept note to:
   - source repo notes
   - architecture notes
   - relevant runtime modules
5. Feed confirmed lessons from AEGIS back into the concept notes

That way the knowledge base compounds instead of becoming a pile of disconnected references.

---

## Related

- [[Research Corpus]]
- [[File Index]]
- [[Architecture]]
- [[Core Engine]]
- [[Research Ingest Workflow]]
