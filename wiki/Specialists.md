# Specialists

**Back to [[Home]]** | See also: [[Agents]], [[Validation Layer]]

---

## Overview

14 focused exploit agents — one per vulnerability class. Invoked by `ExploitAgent` for hypothesis types that benefit from class-specific payload logic.

All use `_native_request()` via the shared `HTTPEngine`. External tool adapters are optional and gated with `is_tool_available()`.

---

## Registry

| Specialist | File | Technique focus | Optional adapter |
|---|---|---|---|
| XSS | `xss_agent.py` | Reflected, Stored, DOM, Blind XSS; WAF mutation | `dalfox` |
| SQLi | `sqli_agent.py` | Union, Boolean-blind, Time-based, Error-based | `sqlmap` |
| SSRF | `ssrf_agent.py` | AWS metadata, internal IPs, DNS rebinding, IPv6 bypass | — |
| IDOR | `idor_agent.py` | Horizontal, vertical, mass assignment | — |
| RCE | `rce_agent.py` | Command injection, SSTI, deserialization gadget chains | `commix` |
| LFI | `lfi_agent.py` | Path traversal, null byte, wrapper exploitation | — |
| XXE | `xxe_agent.py` | Entity injection, blind OOB, XXE-to-RCE chains | — |
| Auth Bypass | `auth_bypass_agent.py` | Broken access control, default creds, bypass mutation | — |
| CSRF | `csrf_agent.py` | Token extraction, SameSite evasion, CORS check | — |
| Open Redirect | `open_redirect_agent.py` | Redirect parameter fuzzing, bypass patterns | — |
| JWT Session | `jwt_session_agent.py` | Signature bypass, algorithm confusion, token manipulation | — |
| Race Condition | `race_condition_agent.py` | `asyncio.gather()` concurrent requests, timing analysis | — |
| Business Logic | `business_logic_agent.py` | Workflow manipulation, state transitions, price abuse | — |
| API | `api_agent.py` | GraphQL introspection, REST fuzzing, parameter pollution | — |

---

## Key Implementation Notes

**XSS** — primary payload contexts: HTML body, HTML attribute, JavaScript, URL. DOM sink inspection via `_native_dom_analysis()` before any Playwright call.

**SQLi** — extracts proof-of-concept only (version, db name, user, table count) — no user data exfiltration.

**SSRF** — probes cloud metadata (`169.254.169.254`), IPv6 bypass (`[::ffff:a9fe:a9fe]`), decimal IP encoding.

**LFI** — file-read indicators checked in response body (`root:`, `/bin/bash`, `[extensions]`).

**XXE** — sends `Content-Type: application/xml` with entity declarations; detects file-read indicators in response.

**CSRF** — sends request with `Origin` header; detects CORS permissiveness from `Access-Control-Allow-Origin` response.

**Open Redirect** — reads `location` header; checks 301/302/307/308 status codes.

**Race Condition** — `asyncio.gather()` fires N concurrent `_native_request` calls; detects state inconsistencies from diverging responses.

---

## Optional Adapter Pattern

```python
# Consistent pattern across all adapter-using specialists:
if not is_tool_available("sqlmap"):
    return {"skipped": True, "reason": "sqlmap not installed"}
result = await self.tool_runner.run("sqlmap", args=[...])
```

The system completes its primary native probe regardless. Adapters add depth, not breadth.

---

## How Specialists Fit in the Pipeline

```
ExploitAgent
  → generic hypotheses → ValidationPipeline directly
  → specialist types (xss/sqli/rce/xxe/lfi/ssrf)
      → get_specialist_agent() with injected http_engine + world_model
      → specialist.run(hypothesis)
      → results fed back into ValidationPipeline
```

"What to test" is decided by the reasoning layer. "How to test this class well" is the specialist's only job.

---

## Related

- [[Agents]]
- [[Reasoning Layer]]
- [[Validation Layer]]
- [[Design Decisions]]
