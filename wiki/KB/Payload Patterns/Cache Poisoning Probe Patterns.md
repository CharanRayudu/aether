# Cache Poisoning Probe Patterns

**Back to [[Payload Pattern Library]]**

---

## Pattern Summary

- Pattern name: cache key and normalization probing
- Vulnerability class: web cache poisoning
- Target surface: cached pages, shared responses, CDN-backed content, intermediaries
- Preconditions: cache key construction differs from origin interpretation

## Payload Family

This family focuses on differential probing:
- header inclusion and exclusion
- query normalization differences
- path normalization quirks
- origin-controlled gadgets reflected into cacheable responses

## Expected Signals

- one request affects subsequent unrelated users
- cached content includes attacker-controlled state
- cache key varies less than origin behavior
- cache hit and miss behavior diverge unexpectedly

## False-Positive Traps

- user-specific caches
- local browser cache effects
- transient reflection that never persists in shared cache

## Useful Variants

- Encoding variants:
  alternate query formatting and path normalization forms
- Context variants:
  redirects, error pages, asset endpoints, CDN-backed pages, API gateways
- Role variants:
  unauthenticated and low-privilege views with shared caches
- Workflow variants:
  warm-cache versus cold-cache differentials

## AEGIS Lessons

- When to try this:
  when responses are cacheable and origin behavior appears more sensitive than cache keys
- When not to try this:
  when every response is clearly private or uncacheable
- Related hypotheses:
  cache key mismatch, normalization disagreement, gadget discovery

## Source Anchors

- [[2026-04-07 - PortSwigger - Practical Web Cache Poisoning]]
- [[2026-04-07 - PortSwigger - Web Cache Entanglement]]
- [[2026-04-07 - PortSwigger - Responsible denial of service with web cache poisoning]]
- [[2026-04-07 - PortSwigger - Bypassing Web Cache Poisoning Countermeasures]]

## Related

- [[Validation and Triage]]
- [[Security Research Notes]]
- [[Vulnerability Case Studies]]
