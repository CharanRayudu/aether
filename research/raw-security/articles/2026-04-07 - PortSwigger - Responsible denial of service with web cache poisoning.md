# Responsible denial of service with web cache poisoning

## Source Metadata

- Source: PortSwigger Research
- URL: https://portswigger.net/research/responsible-denial-of-service-with-web-cache-poisoning
- Published: 2019-10-24
- Saved: 2026-04-07
- Category: cache poisoning, availability impact

## Why This Matters

Helps frame availability-impact findings that arise from cache behavior.

## Summary

This article focuses on using cache poisoning to create responsible proof of denial of service. It is helpful for thinking about availability impact without collapsing into noisy or uncontrolled testing.

## AEGIS Relevance

- Hypothesis / reasoning: Useful when a target shows fragile cache behavior with controllable invalidation or poisoning.
- Validation / triage: Good reference for safer evidence standards in availability-impact scenarios.
- Memory / indexing: Should inform reporting and blast-radius notes for cache-driven DoS.

## Related

- [[Security Research Notes]]
- [[Security Knowledge Base]]