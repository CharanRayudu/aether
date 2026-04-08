# URL Parser Ambiguity Payload Families

**Back to [[Payload Pattern Library]]**

---

## Pattern Summary

- Pattern name: URL parser ambiguity and validation bypasses
- Vulnerability class: SSRF, open redirect, CORS misvalidation, allow-list bypass
- Target surface: user-controlled URLs, redirect targets, webhooks, importers, avatar fetchers
- Preconditions: the application validates a URL in one place and consumes it in another

## Payload Family

This pattern family is about making different layers disagree on what a URL means.

Common families include:
- alternative host encodings
- embedded credentials
- mixed scheme and authority edge cases
- delimiter confusion
- normalization and canonicalization mismatches
- nested or chained redirect representations

## Expected Signals

- allow-list passes but fetch still reaches a blocked host
- validator rejects one form but accepts a semantically equivalent variant
- different layers log different hostnames or schemes
- redirect validation accepts a value that lands on an unintended destination

## False-Positive Traps

- pure formatting differences that do not change effective resolution
- client-side rendering quirks without server-side fetch behavior
- browser-only URL display issues misread as server-side parsing issues

## Useful Variants

- Encoding variants:
  percent encoding, mixed case, dotted and non-dotted forms, alternate IP formats
- Context variants:
  webhook URLs, OAuth redirects, image fetchers, import-from-URL features
- Role variants:
  public versus authenticated URL consumers
- Workflow variants:
  validation at creation time but fetch at execution time

## AEGIS Lessons

- When to try this:
  whenever validation and consumption occur in different components or different times
- When not to try this:
  when the feature never dereferences the URL and only stores it as plain text
- Related hypotheses:
  parser discrepancy, allow-list bypass, SSRF sink discovery, redirect trust failure

## Source Anchors

- [[2026-04-07 - PortSwigger - Introducing the URL validation bypass cheat sheet]]
- [[2026-04-07 - PortSwigger - New crazy payloads in the URL Validation Bypass Cheat Sheet]]
- [[2026-04-07 - PortSwigger - URL validation bypass cheat sheet academy]]

## Related

- [[Validation and Triage]]
- [[Web Vulnerability Classes]]
- [[Security Research Notes]]
