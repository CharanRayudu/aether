"""Scope Enforcement Gate - validates every action against authorized scope.

Role: Foundation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class ScopeViolation:
    action: str
    target: str
    reason: str


class ScopeEnforcer:
    """Safety gate: blocks all out-of-scope actions."""

    def __init__(self, allowed_domains: list[str], excluded_paths: list[str] | None = None,
                 wildcard_scopes: list[str] | None = None):
        self.allowed_domains = [d.lower() for d in allowed_domains]
        self.excluded_paths = [p.lower() for p in (excluded_paths or [])]
        self.wildcard_scopes = [w.lower().lstrip("*.") for w in (wildcard_scopes or [])]
        self.violations: list[ScopeViolation] = []

    def is_domain_allowed(self, domain: str) -> bool:
        domain = domain.lower().split(":")[0]
        if domain in self.allowed_domains:
            return True
        for wd in self.wildcard_scopes:
            if domain == wd or domain.endswith("." + wd):
                return True
        for ad in self.allowed_domains:
            if ad.startswith("*."):
                base = ad[2:]
                if domain == base or domain.endswith("." + base):
                    return True
        return False

    def is_url_allowed(self, url: str) -> bool:
        try:
            parsed = urlparse(url)
            if not self.is_domain_allowed(parsed.hostname or ""):
                return False
            path = parsed.path.lower()
            for ep in self.excluded_paths:
                if path.startswith(ep):
                    return False
            return True
        except Exception:
            return False

    def validate_command(self, command: str) -> bool:
        """Check shell commands for out-of-scope targets."""
        url_pattern = re.compile(r'https?://[^\s"\']+')
        domain_pattern = re.compile(r'(?:^|\s)(?:-[a-z]+\s+)?([a-zA-Z0-9][-a-zA-Z0-9.]+\.[a-zA-Z]{2,})')

        urls = url_pattern.findall(command)
        for url in urls:
            if not self.is_url_allowed(url):
                self.violations.append(ScopeViolation("command", url, "URL out of scope"))
                return False

        if not urls:
            domains = domain_pattern.findall(command)
            for domain in domains:
                if domain in ("github.com", "apt.com"):
                    continue
                if not self.is_domain_allowed(domain):
                    self.violations.append(ScopeViolation("command", domain, "Domain out of scope"))
                    return False

        return True

    def check_and_log(self, action: str, target: str) -> bool:
        allowed = self.is_url_allowed(target) if "://" in target else self.is_domain_allowed(target)
        if not allowed:
            self.violations.append(ScopeViolation(action, target, "Out of scope"))
        return allowed

    def get_violations_summary(self) -> str:
        if not self.violations:
            return "No scope violations."
        lines = [f"  [{v.action}] {v.target}: {v.reason}" for v in self.violations]
        return f"Scope violations ({len(self.violations)}):\n" + "\n".join(lines)
