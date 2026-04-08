# Research Ingest Workflow

**Back to [[Security Knowledge Base]]**

---

## Goal

This note defines how new security material enters the vault.

The goal is to keep the corpus:
- high-signal
- linked
- cumulative
- useful to AEGIS

---

## Workflow

1. Save the raw source in `research/raw-security/`
2. Create a distilled note in one of:
   - `wiki/KB/Research Notes/`
   - `wiki/KB/Payload Patterns/`
   - `wiki/KB/Frameworks/`
3. Link the note to the right concept hubs
4. Promote the most important lessons into stable KB notes
5. Refresh the generated vault index

---

## Folder Guide

### Raw

- `research/raw-security/articles/`
- `research/raw-security/reports/`
- `research/raw-security/advisories/`
- `research/raw-security/payloads/`
- `research/raw-security/papers/`
- `research/raw-security/images/`

### Curated

- `wiki/KB/Research Notes/`
- `wiki/KB/Payload Patterns/`
- `wiki/KB/Frameworks/`
- `wiki/KB/Case Studies/`

---

## Minimum Metadata

Every distilled note should capture:
- title
- source
- saved date
- vulnerability class
- root cause
- preconditions
- signal/evidence
- related concepts

---

## Promotion Rules

Promote a source into a long-lived concept note only if it:
- explains a bug class clearly
- shows a strong validation pattern
- reveals a framework quirk
- teaches a reusable payload family
- improves AEGIS reasoning or triage

---

## Related

- [[Security Research Notes]]
- [[Security Research Source Map]]
- [[Research Ingest Queue]]
- [[Payload Pattern Library]]
- [[Framework Security Notes]]
