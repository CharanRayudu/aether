# Observation Layer

**Back to [[Home]]** | See also: [[Reasoning Layer]], [[Pipeline Phases]]

---

## Overview

Three native modules that turn raw HTTP traffic into structured facts for the reasoning layer.

| Module | File | Produces |
|---|---|---|
| `NativeCrawler` | `aegis/observe/native_crawler.py` | endpoints, forms, tech stack, API schema |
| `AuthMatrixBuilder` | `aegis/observe/auth_matrix.py` | boundary violations, IDOR candidates, escalation paths |
| `StateExplorer` | `aegis/observe/state_explorer.py` | workflow maps, bypass evidence, hypothesis inputs |

All three feed `WorldModel` in real time. All three output `hypothesis_inputs` directly consumable by `HypothesisGenerator`.

---

## NativeCrawler

**File:** `aegis/observe/native_crawler.py`

Primary recon engine. Replaces the old subprocess pipeline (subfinder + httpx + katana + gospider) as the **primary** path.

**What it discovers:**
- `href` / `src` / `action` links via regex extraction
- JS `fetch()` / `axios` calls in script tags
- API-like URL patterns in JS code
- OpenAPI schema at standard paths (`/openapi.json`, `/swagger.json`, `/api-docs`)
- HTML forms with field names and types
- Resource type inference (`/users/{id}` → IDOR candidate, `/admin/` → privileged path)

**On every request it:**
1. Sends via `HTTPEngine`
2. Calls `world_model.observe_exchange(HTTPExchange(...))`

**Key output types:**
- `DiscoveredEndpoint` — url, method, parameters, requires_auth, is_api, has_id_pattern
- `DiscoveredForm` — action_url, method, fields, enctype
- `CrawlResult.to_recon_data()` — converts to orchestrator's `recon_data` format

---

## AuthMatrixBuilder

**File:** `aegis/observe/auth_matrix.py`

Probes every endpoint × every auth role to build a permission matrix.

**Access verdicts:** `ALLOWED`, `DENIED`, `REDIRECT`, `ERROR`, `RATE_LIMITED`, `UNEXPECTED`

`UNEXPECTED` (200 where 403 expected) = automatic IDOR candidate.

**Violation types detected:**

| Type | What it means |
|---|---|
| `idor` | user:alice can read `/api/users/456` (another user's data) |
| `horizontal_idor` | user:bob's access varies by resource ID |
| `escalation` | user:bob can call a DELETE endpoint (admin action) |
| `param_idor` | `?user=123` returns a different user's data |

**Output:**
- `PermissionMatrix` with `violations`, `idor_candidates`, `escalation_paths`
- `to_hypothesis_inputs()` — converts violations to structured hypothesis inputs

Every probe also feeds `WorldModel.observe_access()` for `AuthBoundaryGraph` updates.

---

## StateExplorer

**File:** `aegis/observe/state_explorer.py`

Maps and fuzzes application workflow state machines.

**Known patterns matched automatically:**
- `checkout`: cart → checkout → payment → confirm
- `password_reset`: request → verify → update
- `registration`: signup → verify → profile

**Fuzz strategies:**
- Skip individual states (payment step skip = free items)
- Out-of-order transitions
- Backwards transitions
- Repeat steps (coupon double-use, token reuse)
- Parallel transitions (race conditions)

**Output:**
- `WorkflowMap` with `violations` and `successful_bypasses`
- `to_hypothesis_inputs()` — business logic bypass hypotheses

Most valuable for: coupon reuse, MFA bypass, account takeover chains, idempotency violations.

---

## Recon Data Shape

The full `recon_data` dict passed to the analysis phase:

```
endpoints          — list of DiscoveredEndpoint
forms              — list of DiscoveredForm
tech_stack         — detected frameworks, languages, servers
state_hints        — workflow patterns found
api_schema         — OpenAPI/GraphQL schema if discovered
hypothesis_inputs  — pre-structured inputs from auth matrix + state explorer
subdomains         — from optional adapters (subfinder, gau)
```

---

## Optional Adapters

External discovery tools run only when `is_tool_available()` returns `True`:

| Tool | What it adds |
|---|---|
| `subfinder` | Subdomain enumeration |
| `gau` | Historical URLs from public sources |
| `nmap` | Port scan results |

These enrich `recon_data` but are never required for the pipeline to continue.

---

## Related

- [[Architecture]]
- [[Core Engine]]
- [[Reasoning Layer]]
- [[Pipeline Phases]]
