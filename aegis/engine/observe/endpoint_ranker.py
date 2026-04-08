"""EndpointImportanceRanker — Rank every endpoint 1-5 before hypothesis generation.

Mythos architectural insight: before scanning any file for vulnerabilities, Mythos
ranks every file 1-5 based on exploitation likelihood:
  5 = "takes raw data from the Internet and parses it, or handles user authentication"
  1 = "contains nothing but constants"

Web-app equivalent: rank each discovered endpoint by its attack surface density
BEFORE feeding to HypothesisGenerator. This focuses the expensive validation
pipeline on endpoints that are likely vulnerable, not on `/static/logo.png`.

Ranking signals (parallel to Mythos file signals):
  - Handles user-controlled input (query params, POST body, path params)
  - Auth-related paths (login, token, reset, session, oauth)
  - Raw data parsing (file upload, XML/JSON ingestion, import endpoints)
  - Admin/privileged surfaces
  - ID patterns (IDOR surface)
  - API endpoints vs static resources
  - Response complexity (JSON API vs HTML page vs static)

Output feeds directly into HypothesisGenerator — hypotheses from rank-5 endpoints
get confidence boost; rank-1 endpoints (static, health-check) are deprioritised.

Usage:
    ranker = EndpointImportanceRanker()
    ranked = ranker.rank(crawl_result.endpoints)
    # ranked[0].score == 5.0  ← most dangerous endpoint first
    # Use ranked[:30] for hypothesis generation focus
"""

from __future__ import annotations

import re
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegis.engine.observe.native_crawler import DiscoveredEndpoint

logger = logging.getLogger("aegis.observe.endpoint_ranker")


# ── Scoring rules ─────────────────────────────────────────────────────────────

# Path keyword → score contribution
_PATH_SCORES: list[tuple[re.Pattern, float, str]] = [
    # Score 5 signals — auth handling
    (re.compile(r"/auth|/login|/signin|/token|/oauth|/sso|/saml|/jwt",
                re.I), 2.0, "auth_path"),
    (re.compile(r"/password.?reset|/forgot.?pass|/reset.?token|/verify.?email",
                re.I), 2.0, "credential_reset"),
    (re.compile(r"/admin|/superuser|/root|/internal|/staff|/manage",
                re.I), 1.8, "privileged_path"),
    # Score 4 signals — raw data ingestion
    (re.compile(r"/upload|/import|/ingest|/parse|/convert|/process",
                re.I), 1.5, "data_ingestion"),
    (re.compile(r"/webhook|/callback|/notify|/event|/hook",
                re.I), 1.4, "webhook_handler"),
    (re.compile(r"/api|/v\d|/rest|/graphql|/rpc|/gql",
                re.I), 1.2, "api_surface"),
    # Score 3 signals — user data / IDOR
    (re.compile(r"/profile|/account|/user|/me|/self|/settings",
                re.I), 1.0, "user_data"),
    (re.compile(r"/order|/payment|/billing|/invoice|/transaction",
                re.I), 1.0, "financial_data"),
    (re.compile(r"/message|/inbox|/mail|/notification|/alert",
                re.I), 0.8, "user_comms"),
    (re.compile(r"/search|/query|/find|/filter|/lookup",
                re.I), 0.9, "search_input"),
    # Score 2 signals — general dynamic content
    (re.compile(r"/report|/export|/download|/csv|/pdf",
                re.I), 0.7, "data_export"),
    (re.compile(r"/config|/setting|/preference|/option",
                re.I), 0.6, "config_surface"),
    # Score 1 signals — likely static / low value
    (re.compile(r"/static|/assets|/public|/css|/js|/fonts|/img|/images|/icon",
                re.I), -2.0, "static_resource"),
    (re.compile(r"/health|/ping|/status|/metrics|/ready|/alive",
                re.I), -1.5, "health_check"),
    (re.compile(r"/favicon|/robots\.txt|/sitemap|/manifest",
                re.I), -2.0, "meta_resource"),
]

# File extension → score
_EXT_SCORES: dict[str, float] = {
    ".json": 0.5, ".xml": 0.8, ".graphql": 0.6,
    ".png": -2.0, ".jpg": -2.0, ".jpeg": -2.0, ".gif": -2.0,
    ".svg": -1.5, ".ico": -2.0, ".woff": -2.0, ".woff2": -2.0,
    ".ttf": -2.0, ".css": -1.5, ".map": -1.0,
}

# Method → score contribution
_METHOD_SCORES: dict[str, float] = {
    "GET":    0.3,
    "POST":   0.8,
    "PUT":    0.7,
    "PATCH":  0.7,
    "DELETE": 0.6,
}

# ID pattern → score (IDOR surface)
_ID_PATTERN = re.compile(r"/\d{1,12}|/\{[^}]+\}|/:[\w]+", re.I)
_UUID_PATTERN = re.compile(r"/[0-9a-f]{8}-[0-9a-f-]{27}", re.I)


@dataclass
class RankedEndpoint:
    """Endpoint with Mythos-style importance score."""
    url: str
    method: str
    score: float                        # 1.0–5.0 normalised
    raw_score: float                    # pre-normalisation
    signals: list[str] = field(default_factory=list)   # what drove the score
    parameters: list[str] = field(default_factory=list)
    is_api: bool = False
    has_id_pattern: bool = False
    resource_type: str = ""
    status_code: int = 0
    importance_label: str = ""         # "critical" / "high" / "medium" / "low" / "noise"

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "method": self.method,
            "score": self.score,
            "importance_label": self.importance_label,
            "signals": self.signals,
            "parameters": self.parameters,
            "is_api": self.is_api,
            "has_id_pattern": self.has_id_pattern,
            "resource_type": self.resource_type,
            "status_code": self.status_code,
        }


class EndpointImportanceRanker:
    """Rank endpoints by exploitation likelihood before hypothesis generation.

    Mythos file-ranking equivalent for web attack surfaces.
    Processes all endpoints in O(n) — no HTTP requests made.
    """

    def rank(self, endpoints: list) -> list[RankedEndpoint]:
        """Score and sort all endpoints, highest importance first.

        Args:
            endpoints: list of DiscoveredEndpoint (dataclass or dict)

        Returns:
            list[RankedEndpoint] sorted descending by score
        """
        scored: list[RankedEndpoint] = []
        for ep in endpoints:
            re_ = self._score_endpoint(ep)
            scored.append(re_)

        scored.sort(key=lambda x: x.score, reverse=True)
        logger.info(
            f"[endpoint_ranker] Ranked {len(scored)} endpoints — "
            f"critical={sum(1 for e in scored if e.importance_label == 'critical')} "
            f"high={sum(1 for e in scored if e.importance_label == 'high')} "
            f"noise={sum(1 for e in scored if e.importance_label == 'noise')}"
        )
        return scored

    def rank_and_filter(
        self,
        endpoints: list,
        min_score: float = 2.0,
        max_endpoints: int = 80,
    ) -> list[RankedEndpoint]:
        """Rank and drop noise endpoints below min_score."""
        ranked = self.rank(endpoints)
        filtered = [e for e in ranked if e.score >= min_score][:max_endpoints]
        logger.info(
            f"[endpoint_ranker] After filter(min={min_score}): "
            f"{len(filtered)}/{len(ranked)} endpoints kept"
        )
        return filtered

    def confidence_boost(self, score: float) -> float:
        """Map endpoint score (1-5) to hypothesis confidence boost.

        A hypothesis on a rank-5 endpoint gets +0.20 confidence;
        rank-1 gets -0.10. Matches Mythos prioritisation logic.
        """
        boosts = {5.0: 0.20, 4.0: 0.12, 3.0: 0.05, 2.0: 0.0, 1.0: -0.10}
        # Find closest bucket
        bucket = round(max(1.0, min(5.0, score)))
        return boosts.get(bucket, 0.0)

    # ── Private ───────────────────────────────────────────────────────────────

    def _score_endpoint(self, ep) -> RankedEndpoint:
        """Score a single endpoint across all signals."""
        url = self._attr(ep, "url", "")
        method = (self._attr(ep, "method", "GET") or "GET").upper()
        params = self._attr(ep, "parameters", []) or []
        is_api = self._attr(ep, "is_api", False)
        has_id = self._attr(ep, "has_id_pattern", False)
        resource_type = self._attr(ep, "resource_type", "") or ""
        status = self._attr(ep, "status_code", 0) or 0

        raw = 1.0  # baseline
        signals: list[str] = []

        # Method score
        method_boost = _METHOD_SCORES.get(method, 0.3)
        raw += method_boost

        # Path pattern scores
        path = url.split("?")[0].lower()
        for pattern, boost, label in _PATH_SCORES:
            if pattern.search(path):
                raw += boost
                signals.append(label)

        # File extension
        ext = "." + path.rsplit(".", 1)[-1] if "." in path.split("/")[-1] else ""
        if ext in _EXT_SCORES:
            raw += _EXT_SCORES[ext]
            if _EXT_SCORES[ext] < 0:
                signals.append(f"static_ext({ext})")

        # ID pattern → IDOR surface
        if has_id or _ID_PATTERN.search(path) or _UUID_PATTERN.search(path):
            raw += 0.8
            signals.append("id_pattern")

        # Parameter count — more params = more injection surface
        param_count = len(params)
        if param_count >= 5:
            raw += 0.8
            signals.append(f"many_params({param_count})")
        elif param_count >= 2:
            raw += 0.4
            signals.append(f"params({param_count})")
        elif param_count == 1:
            raw += 0.2

        # API endpoint
        if is_api:
            raw += 0.5
            signals.append("api")

        # Auth/error status → interesting
        if status in (401, 403):
            raw += 0.6
            signals.append(f"auth_gated({status})")
        elif status == 200 and method in ("POST", "PUT", "DELETE"):
            raw += 0.3

        # Resource type boost
        if resource_type in ("user", "admin", "token", "auth", "session"):
            raw += 0.7
            signals.append(f"resource({resource_type})")

        # Normalise to 1.0–5.0
        norm = max(1.0, min(5.0, raw))

        # Label
        if norm >= 4.5:
            label = "critical"
        elif norm >= 3.5:
            label = "high"
        elif norm >= 2.5:
            label = "medium"
        elif norm >= 1.5:
            label = "low"
        else:
            label = "noise"

        return RankedEndpoint(
            url=url,
            method=method,
            score=norm,
            raw_score=raw,
            signals=signals,
            parameters=params if isinstance(params, list) else [],
            is_api=is_api,
            has_id_pattern=bool(has_id),
            resource_type=resource_type,
            status_code=status,
            importance_label=label,
        )

    def _attr(self, ep, attr: str, default):
        if isinstance(ep, dict):
            return ep.get(attr, default)
        return getattr(ep, attr, default)
