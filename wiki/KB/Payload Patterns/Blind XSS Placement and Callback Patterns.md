# Blind XSS Placement and Callback Patterns

**Back to [[Payload Pattern Library]]**

---

## Pattern Summary

- Pattern name: blind XSS placement and delayed execution patterns
- Vulnerability class: XSS
- Target surface: admin panels, support tools, moderation queues, ticketing, analytics, internal views
- Preconditions: attacker-controlled content is rendered later by another user or system

## Payload Family

This pattern focuses less on immediate reflection and more on reliable placement.

Useful families include:
- text fields reviewed by staff
- contact and support workflows
- audit trails and logs
- moderation queues
- profile or settings fields surfaced in internal tools

## Expected Signals

- delayed callback or out-of-band hit
- execution in a privileged or internal viewing context
- rendering in a different frontend than the submission surface

## False-Positive Traps

- content storage without any render path
- sanitization that strips execution but leaves harmless markup
- callbacks triggered by testing infrastructure rather than real rendering

## Useful Variants

- Encoding variants:
  context-aware HTML, attribute, JS string, and URL-context probes
- Context variants:
  markdown renderers, templates, search views, dashboards, admin notes
- Role variants:
  staff-only viewers, support users, moderators, admins
- Workflow variants:
  immediate submission versus queued or batched review

## AEGIS Lessons

- When to try this:
  when user content moves into internal or delayed-review workflows
- When not to try this:
  when there is no evidence of a distinct render path or internal viewer
- Related hypotheses:
  stored XSS, blind XSS, secondary-renderer sink discovery

## Source Anchors

- [[2026-04-07 - Bugcrowd - Blind XSS guide]]
- [[2026-04-07 - Intigriti - Stored XSS Hackademy]]
- [[2026-04-07 - HackerOne - XSS Techniques in Real Environments]]

## Related

- [[Validation and Triage]]
- [[Web Vulnerability Classes]]
- [[Security Research Notes]]
